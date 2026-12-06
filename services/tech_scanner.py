"""
Verix Website Technology & Framework Fingerprinter (Anti-SSRF Safe).
Mendeteksi framework (Laravel, WordPress, Next.js, Django, Express, CodeIgniter, PHP, dll.),
web server/CDN, frontend stack, serta header keamanan dasar secara pasif dari respons HTTP.
"""

import html as _html
import re
import requests


def scan_website_tech(url: str, ssrf_validator, lang: str = 'id') -> dict:
    """
    Lakukan pemindaian pasif (1 request GET ringan, maks 128KB) untuk mendeteksi
    platform, framework, web server/CDN, dan frontend stack dari URL target.
    Semua hop redirect diverifikasi ulang melalui ssrf_validator.
    """
    ok, err = ssrf_validator(url, lang=lang)
    if not ok:
        return {'success': False, 'error': err}

    session = requests.Session()
    headers_req = {
        'User-Agent': 'Verix-TechScanner/1.0 (+https://verix.my.id)',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
    }

    current_url = url
    resp = None
    max_hops = 4
    try:
        for _ in range(max_hops + 1):
            ok_hop, err_hop = ssrf_validator(current_url, lang=lang)
            if not ok_hop:
                return {'success': False, 'error': err_hop}
            resp = session.get(
                current_url,
                headers=headers_req,
                timeout=(4.0, 6.0),
                allow_redirects=False,
                stream=True,
            )
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get('Location')
                resp.close()
                if not loc:
                    break
                current_url = requests.compat.urljoin(current_url, loc)
                continue
            break

        if resp is None:
            return {'success': False, 'error': 'Tidak mendapat respons dari server target.'}

        # Baca maksimal 128 KB agar ringan dan cepat
        chunks = []
        total = 0
        for chunk in resp.iter_content(chunk_size=8192):
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            if total >= 131072:
                break
        resp.close()
        raw_html = b''.join(chunks).decode(resp.encoding or 'utf-8', errors='ignore')
    except requests.exceptions.Timeout:
        return {
            'success': False,
            'error': 'Server target terlalu lama merespons (timeout).' if lang != 'en' else 'Target server timed out.',
        }
    except requests.exceptions.SSLError:
        return {
            'success': False,
            'error': 'Sertifikat SSL target tidak valid atau gagal diverifikasi.' if lang != 'en' else 'Target SSL certificate verification failed.',
        }
    except requests.exceptions.RequestException:
        return {
            'success': False,
            'error': 'Gagal menghubungi URL target. Pastikan website aktif dan dapat diakses publik.' if lang != 'en' else 'Failed to reach target URL. Ensure it is online and publicly accessible.',
        }

    hdrs = {k.lower(): v for k, v in resp.headers.items()}
    # Ambil seluruh Set-Cookie headers (bisa lebih dari satu)
    try:
        set_cookies = resp.raw.headers.getlist('Set-Cookie') if hasattr(resp.raw, 'headers') and hasattr(resp.raw.headers, 'getlist') else []
    except Exception:
        set_cookies = []
    if not set_cookies and 'set-cookie' in hdrs:
        set_cookies = [hdrs['set-cookie']]
    cookie_blob = '\n'.join(set_cookies)
    cookie_low = cookie_blob.lower()
    html_low = raw_html.lower()

    # Ekstrak <title>
    title_match = re.search(r'<title[^>]*>(.*?)</title>', raw_html, re.I | re.S)
    page_title = ''
    if title_match:
        page_title = re.sub(r'\s+', ' ', _html.unescape(title_match.group(1))).strip()[:100]
        # Normalisasi dash panjang pada judul jika ada
        page_title = page_title.replace('\u2014', '-').replace('\u2013', '-')

    # Ekstrak runtime / X-Powered-By
    powered_by = hdrs.get('x-powered-by', '').strip()
    server_hdr = hdrs.get('server', '').strip()
    runtime = ''
    php_m = re.search(r'php/?([\d.]+)?', powered_by, re.I)
    if php_m:
        runtime = f"PHP {php_m.group(1)}" if php_m.group(1) else 'PHP'

    # ── 1. Deteksi Framework / CMS ───────────────────────────────────────────
    framework = 'Custom Web App'
    platform_key = 'webapp'
    evidence = []

    # Laravel (sangat akurat via encrypted cookie XSRF-TOKEN=eyJpdiI6, laravel_session, Livewire, Inertia, Vite + PHP)
    is_laravel = False
    if 'laravel_session=' in cookie_low:
        is_laravel = True
        evidence.append('Cookie laravel_session')
    if 'xsrf-token=eyjpdi' in cookie_low or 'xsrf-token=eyjpdi' in cookie_low.replace('%3d', '='):
        is_laravel = True
        evidence.append('Encrypted Laravel XSRF-TOKEN')
    if 'x-livewire' in hdrs or 'livewire' in html_low or 'wire:id=' in html_low:
        is_laravel = True
        evidence.append('Laravel Livewire')
    if ('x-inertia' in hdrs or 'data-page="{&quot;component&quot;' in html_low) and ('php' in powered_by.lower() or 'xsrf-token' in cookie_low):
        is_laravel = True
        evidence.append('Laravel Inertia')
    if not is_laravel and php_m and '/build/assets/' in html_low and ('csrf-token' in html_low or 'xsrf-token=' in cookie_low):
        is_laravel = True
        evidence.append('PHP + Vite /build/assets')

    # WordPress
    is_wp = any(s in html_low for s in ('/wp-content/', '/wp-includes/', 'wp-json')) or bool(
        re.search(r'<meta[^>]+name=["\']generator["\'][^>]+wordpress', html_low)
    )

    # Next.js / Nuxt / Django / CodeIgniter / Express / Flask / ASP.NET
    is_next = ('/_next/static/' in html_low) or ('__next_data__' in html_low) or ('next.js' in powered_by.lower())
    is_nuxt = ('/_nuxt/' in html_low) or ('__nuxt__' in html_low)
    is_ci = ('ci_session=' in cookie_low)
    is_django = ('csrftoken=' in cookie_low and 'csrfmiddlewaretoken' in html_low)
    is_express = ('express' in powered_by.lower()) or ('connect.sid=' in cookie_low)
    is_aspnet = ('asp.net' in powered_by.lower()) or ('asp.net_sessionid=' in cookie_low) or ('__viewstate' in html_low)
    is_flask = ('werkzeug' in server_hdr.lower()) or ('gunicorn' in server_hdr.lower())

    if is_laravel:
        framework = 'Laravel'
        platform_key = 'laravel'
        if not runtime:
            runtime = 'PHP'
    elif is_wp:
        framework = 'WordPress'
        platform_key = 'wordpress'
        evidence.append('wp-content / wp-includes')
        if not runtime:
            runtime = 'PHP'
    elif is_next:
        framework = 'Next.js'
        platform_key = 'webapp'
        runtime = 'Node.js'
        evidence.append('/_next/static')
    elif is_nuxt:
        framework = 'Nuxt.js'
        platform_key = 'webapp'
        runtime = 'Node.js'
        evidence.append('/_nuxt/')
    elif is_ci:
        framework = 'CodeIgniter'
        platform_key = 'laravel'
        if not runtime:
            runtime = 'PHP'
        evidence.append('Cookie ci_session')
    elif is_django:
        framework = 'Django'
        platform_key = 'webapp'
        runtime = 'Python'
        evidence.append('Django CSRF')
    elif is_express:
        framework = 'Express.js'
        platform_key = 'webapp'
        runtime = 'Node.js'
        evidence.append('Express header/session')
    elif is_aspnet:
        framework = 'ASP.NET'
        platform_key = 'webapp'
        runtime = '.NET'
        evidence.append('ASP.NET signature')
    elif is_flask:
        framework = 'Flask / Python'
        platform_key = 'webapp'
        runtime = 'Python'
        evidence.append(server_hdr)
    elif php_m or 'phpsessid=' in cookie_low:
        framework = 'PHP Native'
        platform_key = 'laravel'
        if not runtime:
            runtime = 'PHP'
        evidence.append(powered_by or 'PHPSESSID')

    # ── 2. Web Server / Hosting / CDN ────────────────────────────────────────
    infra = []
    srv_low = server_hdr.lower()
    if 'cf-ray' in hdrs or 'cloudflare' in srv_low:
        infra.append('Cloudflare')
    if 'x-vercel-id' in hdrs or 'vercel' in srv_low:
        infra.append('Vercel')
    if 'x-nf-request-id' in hdrs or 'netlify' in srv_low:
        infra.append('Netlify')
    if 'nginx' in srv_low:
        infra.append('Nginx')
    elif 'apache' in srv_low:
        infra.append('Apache')
    elif 'litespeed' in srv_low:
        infra.append('LiteSpeed')
    elif 'caddy' in srv_low:
        infra.append('Caddy')
    elif 'microsoft-iis' in srv_low:
        infra.append('IIS')
    elif server_hdr and not infra:
        infra.append(server_hdr[:40])

    # ── 3. Frontend / UI Stack ───────────────────────────────────────────────
    frontend = []
    if '/build/assets/' in html_low or '@vite/client' in html_low or 'vite' in html_low:
        frontend.append('Vite')
    if 'livewire' in html_low or 'wire:id=' in html_low:
        frontend.append('Livewire')
    if 'inertia' in html_low or 'x-inertia' in hdrs:
        frontend.append('Inertia.js')
    if 'filament' in html_low:
        frontend.append('Filament')
    if 'tailwind' in html_low or re.search(r'class=["\'][^"\']*\b(?:flex|grid|bg-(?:slate|gray|emerald|blue)-\d{2,3}|rounded-xl)\b', html_low):
        frontend.append('Tailwind CSS')
    if 'bootstrap' in html_low:
        frontend.append('Bootstrap')
    if 'alpinejs' in html_low or 'x-data=' in html_low:
        frontend.append('Alpine.js')
    if 'react' in html_low or '__next_data__' in html_low:
        frontend.append('React')
    if 'vue' in html_low or 'data-v-' in html_low:
        frontend.append('Vue.js')
    if 'jquery' in html_low:
        frontend.append('jQuery')

    # ── 4. Rekomendasi Metode Proteksi Verix ─────────────────────────────────
    if platform_key == 'laravel':
        rec = (
            'Cocok dengan Reverse Proxy WAF atau PHP Security Agent (bisa dipasang di public/index.php Laravel).'
            if lang != 'en'
            else 'Works great with Reverse Proxy WAF or PHP Security Agent (embeddable in Laravel public/index.php).'
        )
    elif platform_key == 'wordpress':
        rec = (
            'Cocok dengan Plugin WordPress Verix atau Reverse Proxy WAF tanpa ubah kode.'
            if lang != 'en'
            else 'Works great with the Verix WordPress Plugin or zero-code Reverse Proxy WAF.'
        )
    else:
        rec = (
            'Disarankan menggunakan Reverse Proxy WAF Gateway (tanpa ubah kode aplikasi).'
            if lang != 'en'
            else 'Recommended: Reverse Proxy WAF Gateway (zero application code changes).'
        )

    return {
        'success': True,
        'final_url': resp.url or current_url,
        'status_code': resp.status_code,
        'title': page_title,
        'framework': framework,
        'runtime': runtime,
        'platform_key': platform_key,
        'infra': infra,
        'frontend': frontend[:5],
        'evidence': evidence[:4],
        'recommendation': rec,
    }
