"""Lightweight technology fingerprinting from public response data. Never invents detections."""
from __future__ import annotations

import re

REQUESTED_CATEGORIES = ["CMS", "Frontend Framework", "Backend Framework", "Web Server", "JavaScript Library",
                        "CSS Framework", "Analytics", "CDN", "Caching", "E-commerce"]

# (name, category, [(source, regex, strong)])
# sources: header:<name>, html, url (script/link/img URLs), meta (generator), cookie
SIGNATURES: list[tuple[str, str, list[tuple[str, str, bool]]]] = [
    ("WordPress", "CMS", [("url", r"/wp-content/|/wp-includes/", True), ("meta", r"WordPress", True), ("header:link", r"wp-json", False), ("html", r"wp-emoji-release", False)]),
    ("Joomla", "CMS", [("meta", r"Joomla", True), ("url", r"/media/jui/|/components/com_", False)]),
    ("Drupal", "CMS", [("meta", r"Drupal", True), ("header:x-generator", r"Drupal", True), ("url", r"/sites/default/files/", False)]),
    ("Wix", "CMS", [("url", r"static\.parastorage\.com|wixstatic\.com", True), ("header:x-wix-request-id", r".", True)]),
    ("Squarespace", "CMS", [("url", r"static1\.squarespace\.com|squarespace-cdn", True)]),
    ("Ghost", "CMS", [("meta", r"Ghost", True)]),
    ("WooCommerce", "E-commerce", [("url", r"/plugins/woocommerce/", True), ("html", r"woocommerce", False), ("cookie", r"^woocommerce_|^wp_woocommerce_session", True)]),
    ("Shopify", "E-commerce", [("url", r"cdn\.shopify\.com", True), ("header:x-shopid", r".", True), ("cookie", r"^_shopify", False)]),
    ("Magento", "E-commerce", [("url", r"/static/frontend/Magento|mage/", False), ("cookie", r"^mage-cache|^PHPSESSID$", False), ("html", r"Magento_", True)]),
    ("PrestaShop", "E-commerce", [("meta", r"PrestaShop", True), ("html", r"prestashop", False)]),
    ("Elementor", "Page Builder", [("url", r"/plugins/elementor", True), ("meta", r"Elementor", True), ("html", r"elementor-", False)]),
    ("React", "Frontend Framework", [("html", r"data-reactroot|data-reactid", True), ("url", r"react(?:-dom)?(?:\.production)?(?:\.min)?\.js", True), ("html", r"__REACT_DEVTOOLS", False)]),
    ("Next.js", "Frontend Framework", [("url", r"/_next/static/", True), ("header:x-powered-by", r"Next\.js", True), ("html", r"__NEXT_DATA__", True)]),
    ("Nuxt", "Frontend Framework", [("url", r"/_nuxt/", True), ("html", r"__NUXT__", True)]),
    ("Vue.js", "Frontend Framework", [("url", r"vue(?:\.runtime)?(?:\.global)?(?:\.prod)?(?:\.min)?\.js", True), ("html", r"data-v-[0-9a-f]{6,}", False), ("html", r"data-server-rendered", False)]),
    ("Angular", "Frontend Framework", [("html", r"ng-version=", True), ("url", r"angular(?:\.min)?\.js", True), ("html", r"\bng-app\b", False)]),
    ("Svelte", "Frontend Framework", [("html", r"svelte-[a-z0-9]{5,}", False), ("url", r"svelte", False)]),
    ("jQuery", "JavaScript Library", [("url", r"jquery[-.\d]*(?:\.min)?\.js", True)]),
    ("Lodash", "JavaScript Library", [("url", r"lodash(?:\.min)?\.js", True)]),
    ("Alpine.js", "JavaScript Library", [("url", r"alpine(?:js)?(?:\.min)?\.js", True), ("html", r"x-data=", False)]),
    ("Bootstrap", "CSS Framework", [("url", r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)", True), ("html", r'class="[^"]*\b(?:container-fluid|col-(?:md|lg|sm)-\d+)\b', False)]),
    ("Tailwind CSS", "CSS Framework", [("url", r"tailwind(?:css)?(?:\.min)?\.css|cdn\.tailwindcss\.com", True), ("html", r'class="[^"]*\b(?:md|lg|sm):(?:flex|grid|hidden|w-\d+)', False)]),
    ("Font Awesome", "CSS Framework", [("url", r"font-?awesome|fontawesome", True)]),
    ("Nginx", "Web Server", [("header:server", r"nginx", True)]),
    ("Apache", "Web Server", [("header:server", r"apache", True)]),
    ("LiteSpeed", "Web Server", [("header:server", r"litespeed", True)]),
    ("Microsoft IIS", "Web Server", [("header:server", r"IIS", True)]),
    ("Caddy", "Web Server", [("header:server", r"caddy", True)]),
    ("OpenResty", "Web Server", [("header:server", r"openresty", True)]),
    ("PHP", "Backend Framework", [("header:x-powered-by", r"PHP", True), ("cookie", r"^PHPSESSID$", False)]),
    ("ASP.NET", "Backend Framework", [("header:x-powered-by", r"ASP\.NET", True), ("header:x-aspnet-version", r".", True), ("cookie", r"^ASP\.NET_SessionId$", True)]),
    ("Express", "Backend Framework", [("header:x-powered-by", r"Express", True)]),
    ("Laravel", "Backend Framework", [("cookie", r"^laravel_session$", True), ("cookie", r"^XSRF-TOKEN$", False)]),
    ("Django", "Backend Framework", [("cookie", r"^csrftoken$", False), ("html", r"csrfmiddlewaretoken", False)]),
    ("Ruby on Rails", "Backend Framework", [("meta", r"^$", False), ("html", r'name="csrf-param"', False), ("header:x-runtime", r"^\d", False)]),
    ("Cloudflare", "CDN", [("header:server", r"cloudflare", True), ("header:cf-ray", r".", True), ("cookie", r"^__cf_bm$|^cf_clearance$", False)]),
    ("Fastly", "CDN", [("header:x-served-by", r"cache-", False), ("header:x-fastly-request-id", r".", True), ("header:via", r"varnish", False)]),
    ("Akamai", "CDN", [("header:server", r"AkamaiGHost|AkamaiNetStorage", True), ("header:x-akamai-transformed", r".", True)]),
    ("Amazon CloudFront", "CDN", [("header:x-amz-cf-id", r".", True), ("header:via", r"CloudFront", True)]),
    ("Sucuri", "CDN", [("header:x-sucuri-id", r".", True), ("header:server", r"Sucuri", True)]),
    ("ArvanCloud", "CDN", [("header:server", r"ArvanCloud", True), ("header:ar-cache-status", r".", False)]),
    ("BunnyCDN", "CDN", [("header:server", r"BunnyCDN", True)]),
    ("Varnish", "Caching", [("header:x-varnish", r".", True), ("header:via", r"varnish", True)]),
    ("LiteSpeed Cache", "Caching", [("header:x-litespeed-cache", r".", True), ("html", r"Page generated by LiteSpeed Cache", True)]),
    ("WP Rocket", "Caching", [("html", r"WP Rocket", True), ("url", r"/wp-rocket", False)]),
    ("Nginx FastCGI Cache", "Caching", [("header:x-fastcgi-cache", r".", True)]),
    ("Google Analytics", "Analytics", [("url", r"google-analytics\.com/(?:analytics|ga)\.js|googletagmanager\.com/gtag/js", True), ("html", r"gtag\(\s*['\"]config", False)]),
    ("Google Tag Manager", "Analytics", [("url", r"googletagmanager\.com/gtm\.js", True), ("html", r"GTM-[A-Z0-9]{4,}", False)]),
    ("Matomo", "Analytics", [("url", r"matomo\.js|piwik\.js", True)]),
    ("Yandex Metrica", "Analytics", [("url", r"mc\.yandex\.ru/metrika", True)]),
    ("Meta Pixel", "Analytics", [("url", r"connect\.facebook\.net/.*/fbevents\.js", True)]),
    ("Hotjar", "Analytics", [("url", r"static\.hotjar\.com", True)]),
]


def _extract_urls(body: str) -> list[str]:
    return re.findall(r"""(?:src|href|data-src)\s*=\s*["']([^"'>\s]+)""", body, re.I)[:500]


def _generators(body: str) -> list[str]:
    a = re.findall(r"""<meta[^>]+name=["']generator["'][^>]*content=["']([^"']+)""", body, re.I)
    b = re.findall(r"""<meta[^>]+content=["']([^"']+)["'][^>]*name=["']generator["']""", body, re.I)
    return a + b


def _match(source, pattern, headers, body, urls, gens, cookies):
    if source.startswith("header:"):
        name = source[7:]
        value = headers.get(name)
        if value and re.search(pattern, value, re.I):
            return f"Header {name}: {value[:70]}"
    elif source == "html":
        m = re.search(pattern, body, re.I)
        if m:
            return f"HTML markup: {m.group(0)[:50]}"
    elif source == "url":
        for url in urls:
            if re.search(pattern, url, re.I):
                return f"Asset URL: {url[:90]}"
    elif source == "meta":
        for gen in gens:
            if re.search(pattern, gen, re.I):
                return f"Meta generator: {gen[:60]}"
    elif source == "cookie":
        for name in cookies:
            if re.search(pattern, name, re.I):
                return f"Cookie name: {name}"
    return None


def detect(headers: dict, body: str, cookie_names: list[str]) -> dict:
    headers = {k.lower(): v for k, v in (headers or {}).items()}
    body = body or ""
    urls, gens = _extract_urls(body), _generators(body)
    found = []
    for name, category, rules in SIGNATURES:
        strong, weak = [], []
        for source, pattern, is_strong in rules:
            evidence = _match(source, pattern, headers, body, urls, gens, cookie_names or [])
            if evidence:
                (strong if is_strong else weak).append(evidence)
        if strong:
            status, confidence = "Detected", ("High" if len(strong) + len(weak) >= 2 else "Medium")
        elif weak:
            status, confidence = "Likely", "Low"
        else:
            continue
        found.append({"name": name, "category": category, "status": status, "confidence": confidence,
                      "evidence": "; ".join((strong + weak)[:4])})
    present = {t["category"] for t in found}
    return {"technologies": found,
            "not_detected_categories": [c for c in REQUESTED_CATEGORIES if c not in present],
            "note": "Detection uses only public headers, markup, asset URLs and cookies. The real back-end language or framework cannot always be determined."}
