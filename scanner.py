"""
scanner.py — WebRecon scanning backend
Implements the Lesson 1 methodology:
  Phase 1: HTTP headers grab + analysis
  Phase 2: Technology fingerprinting (whatweb + header/body analysis)
  Phase 3: CVE lookup via NVD API (nvdlib)
  Phase 4: CMS-specific probes (WordPress / Drupal / Joomla)
  Phase 5: Security headers audit
"""

import os
import re
import json
import time
import tempfile
import subprocess
from datetime import datetime
from urllib.parse import urlparse

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Optional NVD API key — set env var NVD_API_KEY for faster lookups (50 req/30s vs 5 req/30s)
NVD_API_KEY = os.environ.get("NVD_API_KEY", None)
NVD_DELAY   = 0.6 if NVD_API_KEY else 6.5   # seconds between NVD requests (nvdlib default ignores key)
MAX_CVE_TECHS = 8                             # cap CVE lookups to keep scan time reasonable

# Tags that whatweb detects but are noise for CVE lookups
SKIP_CVE_TAGS = {
    "Cookies", "Email", "HTML5", "Script", "Title", "Meta", "Open Graph",
    "Viewport Meta", "Probably", "Country", "IP", "Apache Tomcat",
    "Google Analytics", "Google Tag Manager", "Google Font API",
    "Hotjar", "Mixpanel", "Facebook", "Twitter",
    "Cloudflare", "Fastly", "Akamai", "Amazon CloudFront",
    "reCAPTCHA", "hCaptcha",
    "Stripe", "PayPal", "Braintree",
    "Font Awesome",
}

# Technologies to prioritise for CVE lookup (checked first, capped at MAX_CVE_TECHS total)
CVE_PRIORITY = [
    "WordPress", "Drupal", "Joomla", "Magento", "PrestaShop",
    "Apache", "Nginx", "IIS", "LiteSpeed",
    "PHP", "Python", "Ruby", "Java",
    "jQuery", "Bootstrap", "Angular", "React", "Vue",
    "Django", "Laravel", "Rails", "ASP.NET",
    "OpenSSL", "libssl",
]

SECURITY_HEADER_CHECKS = [
    ("Strict-Transport-Security",  "HSTS",                    "HIGH",   "Missing HSTS allows HTTP downgrade attacks"),
    ("Content-Security-Policy",    "Content-Security-Policy", "HIGH",   "Missing CSP leaves XSS attacks wide open"),
    ("X-Frame-Options",            "Clickjacking Protection", "MEDIUM", "Missing allows site to be framed (clickjacking)"),
    ("X-Content-Type-Options",     "MIME Sniffing",           "LOW",    "Missing allows MIME-type confusion attacks"),
    ("Referrer-Policy",            "Referrer Policy",         "LOW",    "Missing leaks full URLs in Referer headers"),
    ("Permissions-Policy",         "Permissions Policy",      "LOW",    "Missing allows full access to browser features"),
]

REVEALING_HEADERS = [
    "Server", "X-Powered-By", "X-Generator", "X-AspNet-Version",
    "X-AspNetMvc-Version", "X-Drupal-Cache", "X-Varnish", "Via",
]

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:122.0) "
    "Gecko/20100101 Firefox/122.0"
)


class Scanner:
    def __init__(self, url: str, log_cb, phase_cb):
        self.url      = self._normalize(url)
        self.base_url = self._base(self.url)
        self.log      = log_cb    # log_cb(str)
        self.phase    = phase_cb  # phase_cb(phase_id, status, detail='')

        self.results = {
            "url":              self.url,
            "scan_time":        datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "headers_raw":      {},
            "techs":            [],
            "cves":             {},
            "cms_findings":     [],
            "security_headers": {},
            "errors":           [],
        }

    # ── Public ────────────────────────────────────────────────────────────────

    def run(self) -> dict:
        # Phase 1 — HTTP headers
        self.phase("headers", "running")
        self.log("Fetching HTTP response headers...")
        h = self._phase_headers()
        self.results["headers_raw"] = h
        if "error" in h:
            self.log(f"  ERROR: {h['error']}")
            self.phase("headers", "error", "failed")
        else:
            count = len(h.get("headers", {}))
            self.log(f"  Got {count} headers  |  HTTP {h.get('status')}  |  Final URL: {h.get('final_url')}")
            self.phase("headers", "done", f"HTTP {h.get('status')}")

        # Phase 2 — Fingerprinting
        self.phase("fingerprint", "running")
        self.log("Running whatweb + header/body analysis...")
        techs = self._phase_fingerprint(h)
        self.results["techs"] = techs
        self.log(f"  Detected {len(techs)} technologies:")
        for t in techs[:8]:
            ver = f" {t['version']}" if t.get("version") else ""
            self.log(f"    → {t['name']}{ver}")
        if len(techs) > 8:
            self.log(f"    → ... and {len(techs)-8} more")
        self.phase("fingerprint", "done", f"{len(techs)} found")

        # Phase 3 — CVE lookup
        self.phase("cve", "running")
        cve_pool = [t for t in techs if t["name"] not in SKIP_CVE_TAGS]
        cve_pool = self._prioritise(cve_pool)[:MAX_CVE_TECHS]
        self.log(f"CVE lookup: querying NVD for {len(cve_pool)} technologies")
        if not NVD_API_KEY:
            self.log(f"  (No NVD_API_KEY set — using free tier, ~{NVD_DELAY}s delay per tech)")
        cves = self._phase_cve(cve_pool)
        self.results["cves"] = cves
        total = sum(len(v) for v in cves.values() if isinstance(v, list))
        self.log(f"  Found {total} CVEs total")
        self.phase("cve", "done", f"{total} CVEs")

        # Phase 4 — CMS probes
        self.phase("cms", "running")
        self.log("Running CMS-specific probes...")
        findings = self._phase_cms(techs)
        self.results["cms_findings"] = findings
        self.log(f"  {len(findings)} CMS findings")
        self.phase("cms", "done", f"{len(findings)} findings")

        # Phase 5 — Security headers
        self.phase("secheaders", "running")
        self.log("Auditing security headers...")
        sec = self._phase_security_headers(h.get("headers", {}))
        self.results["security_headers"] = sec
        missing = sum(1 for c in sec.get("checks", []) if not c["present"])
        self.log(f"  {missing} security headers missing")
        self.phase("secheaders", "done", f"{missing} missing")

        return self.results

    # ── Phase 1: HTTP Headers ─────────────────────────────────────────────────

    def _phase_headers(self) -> dict:
        try:
            r = requests.get(
                self.url,
                timeout=15,
                allow_redirects=True,
                verify=False,
                headers={"User-Agent": BROWSER_UA},
            )
            return {
                "status":    r.status_code,
                "final_url": r.url,
                "headers":   dict(r.headers),
                "body":      r.text[:10000],
            }
        except Exception as e:
            return {"error": str(e)}

    # ── Phase 2: Fingerprinting ───────────────────────────────────────────────

    def _phase_fingerprint(self, h: dict) -> list:
        seen  = {}   # name_lower → index in list
        techs = []

        def add(tech):
            key = tech["name"].lower()
            if key not in seen:
                seen[key] = len(techs)
                techs.append(tech)
            else:
                # Merge version info if we now have one and didn't before
                idx = seen[key]
                if not techs[idx].get("version") and tech.get("version"):
                    techs[idx]["version"] = tech["version"]

        # whatweb first (most comprehensive)
        for t in self._run_whatweb():
            add(t)

        # Supplement from headers + body
        if not h.get("error"):
            for t in self._fingerprint_headers_body(h.get("headers", {}), h.get("body", "")):
                add(t)

        return techs

    def _run_whatweb(self) -> list:
        tmp = tempfile.mktemp(suffix=".json")
        try:
            subprocess.run(
                ["whatweb", "--log-json", tmp, "-a", "1", self.url],
                capture_output=True, timeout=90, text=True,
            )
            if not os.path.exists(tmp):
                return []
            with open(tmp) as f:
                raw = f.read().strip()
            if not raw:
                return []

            # whatweb on Ruby 3.4 outputs [[{...}]] (double-bracketed)
            # instead of the expected [{...}].  Unwrap if needed.
            try:
                data = json.loads(raw)
            except json.JSONDecodeError:
                raw2 = raw.strip()
                if raw2.startswith("[") and raw2.endswith("]"):
                    data = json.loads(raw2[1:-1].strip())
                else:
                    raise

            # If we got [[{...}]], unwrap one level
            if data and isinstance(data[0], list):
                data = data[0]

            plugins = data[0].get("plugins", {}) if data and isinstance(data[0], dict) else {}
            NOISE = {
                "Cookies", "Email", "HTML5", "Script", "Title", "Meta",
                "Open Graph", "Viewport Meta", "Probably", "Country", "IP",
                "Frame", "Open-Graph-Protocol", "Strict-Transport-Security",
                "UncommonHeaders", "X-Frame-Options", "HTTPServer",
                "X-Powered-By", "MetaGenerator",   # handled below with richer logic
            }
            techs = []
            for name, info in plugins.items():
                if name in NOISE:
                    continue
                version = None
                if isinstance(info, dict):
                    if info.get("version"):
                        version = str(info["version"][0])
                techs.append({"name": name, "version": version, "source": "whatweb"})

            # Enrich from headers whatweb suppressed
            for name, info in plugins.items():
                if not isinstance(info, dict):
                    continue
                strings = info.get("string", [])
                if name == "HTTPServer" and strings:
                    s = strings[0]
                    m = re.search(r"(Apache|nginx|IIS|LiteSpeed)[/\s]*([\d.]*)", s, re.I)
                    if m:
                        techs.append({"name": m.group(1), "version": m.group(2) or None, "source": "whatweb"})
                    else:
                        techs.append({"name": "Web Server: " + s, "version": None, "source": "whatweb"})
                elif name == "MetaGenerator" and strings:
                    s = strings[0]
                    m = re.search(r"WordPress\s*([\d.]+)", s, re.I)
                    if m:
                        # find existing WordPress entry and set version
                        for t in techs:
                            if t["name"].lower() == "wordpress" and not t.get("version"):
                                t["version"] = m.group(1)
                                break
                        else:
                            techs.append({"name": "WordPress", "version": m.group(1), "source": "whatweb"})
                    m2 = re.search(r"Drupal\s*([\d.]+)", s, re.I)
                    if m2:
                        techs.append({"name": "Drupal", "version": m2.group(1), "source": "whatweb"})
                elif name == "X-Powered-By" and strings:
                    s = strings[0]
                    mp = re.search(r"PHP/([\d.]+)", s, re.I)
                    if mp:
                        techs.append({"name": "PHP", "version": mp.group(1), "source": "whatweb"})
            return techs
        except Exception as e:
            self.log(f"  whatweb error: {e}")
            return []
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def _fingerprint_headers_body(self, headers: dict, body: str) -> list:
        """
        Rich Python-based fingerprinting from HTTP headers + page body.
        Runs in parallel with / after whatweb to fill gaps.
        """
        low   = {k.lower(): v for k, v in headers.items()}
        techs = []

        def add(name, version=None, source="header"):
            techs.append({"name": name, "version": version, "source": source})

        # ── Server header ─────────────────────────────────────────────
        server = low.get("server", "")
        if server:
            add("Web Server: " + server, source="header")
            m = re.search(r"Apache/([\d.]+)", server)
            if m: add("Apache", m.group(1))
            m = re.search(r"nginx/([\d.]+)", server, re.I)
            if m: add("Nginx", m.group(1))
            if "IIS" in server:
                m = re.search(r"IIS/([\d.]+)", server)
                add("IIS", m.group(1) if m else None)
            if "LiteSpeed" in server:
                add("LiteSpeed", None)

        # ── X-Powered-By ──────────────────────────────────────────────
        xpb = low.get("x-powered-by", "")
        if xpb:
            add("X-Powered-By: " + xpb, source="header")
            m = re.search(r"PHP/([\d.]+)", xpb, re.I)
            if m: add("PHP", m.group(1))
            if "ASP.NET" in xpb:
                m = re.search(r"ASP\.NET\s+([\d.]+)", xpb)
                add("ASP.NET", m.group(1) if m else None)
            if "Express" in xpb:
                add("Node.js / Express", None)

        # ── Generator header / X-Generator ────────────────────────────
        gen = low.get("x-generator", "") or low.get("x-cms", "")
        if gen:
            add("X-Generator: " + gen, source="header")
            m = re.search(r"Drupal\s*([\d.]+)", gen, re.I)
            if m: add("Drupal", m.group(1))
            m = re.search(r"WordPress\s*([\d.]+)", gen, re.I)
            if m: add("WordPress", m.group(1))

        # ── Cookie-based signals ──────────────────────────────────────
        cookie = low.get("set-cookie", "")
        if "JSESSIONID"      in cookie: add("Java/Tomcat", source="cookie")
        if "ASP.NET_SessionId" in cookie: add("ASP.NET", source="cookie")
        if "PHPSESSID"       in cookie: add("PHP", source="cookie")
        if "laravel_session" in cookie: add("Laravel (PHP)", source="cookie")
        if "django"          in cookie.lower(): add("Django (Python)", source="cookie")
        if "rack.session"    in cookie: add("Ruby on Rails", source="cookie")

        # ── CDN / Security headers ────────────────────────────────────
        if "cf-ray" in low or "cf-cache-status" in low:
            add("Cloudflare CDN", source="header")
        if "x-fastly-request-id" in low or low.get("via", "").find("varnish") != -1:
            add("Fastly CDN", source="header")
        if low.get("via", "").find("akamai") != -1 or "akamai" in low.get("server","").lower():
            add("Akamai CDN", source="header")
        if "x-amz-cf-id" in low or "cloudfront" in low.get("via","").lower():
            add("AWS CloudFront", source="header")

        # ── Link header ───────────────────────────────────────────────
        link = low.get("link", "")
        if "wp-json" in link:
            add("WordPress REST API", source="header")

        # ── Body patterns ─────────────────────────────────────────────
        if not body:
            return techs

        b = body

        # WordPress
        if "wp-content" in b or "wp-json" in b or "wp-includes" in b:
            m = re.search(r"WordPress\s*([\d.]+)", b)
            ver = m.group(1) if m else None
            # Try meta generator
            mg = re.search(r'<meta name="generator" content="WordPress\s*([\d.]+)', b, re.I)
            if mg: ver = mg.group(1)
            add("WordPress", ver, "body")

        # Drupal
        if "Drupal.settings" in b or "/sites/default/files/" in b or "drupal.org" in b:
            m = re.search(r"Drupal\s*([\d.]+)", b, re.I)
            add("Drupal", m.group(1) if m else None, "body")

        # Joomla
        if "/components/com_" in b or "joomla" in b.lower():
            m = re.search(r"Joomla!\s*([\d.]+)", b, re.I)
            add("Joomla", m.group(1) if m else None, "body")

        # jQuery
        m = re.search(r"jquery[.-]([\d.]+)(\.min)?\.js", b, re.I)
        if m: add("jQuery", m.group(1), "body")

        # Bootstrap
        m = re.search(r"bootstrap[.-]([\d.]+)(\.min)?\.(?:js|css)", b, re.I)
        if m: add("Bootstrap", m.group(1), "body")

        # React
        if "react.development.js" in b or "react.production.min.js" in b or "__NEXT_DATA__" in b:
            m = re.search(r"React\s+v([\d.]+)", b)
            add("React", m.group(1) if m else None, "body")

        # Next.js
        if "__NEXT_DATA__" in b or "/_next/static/" in b:
            add("Next.js", None, "body")

        # Vue.js
        if "vue.runtime" in b.lower() or "__vue__" in b:
            add("Vue.js", None, "body")

        # Angular
        if "ng-version=" in b or "angular.js" in b.lower():
            m = re.search(r'ng-version="([\d.]+)"', b)
            add("Angular", m.group(1) if m else None, "body")

        # Shopify
        if "cdn.shopify.com" in b or "Shopify.theme" in b:
            add("Shopify", None, "body")

        # Magento
        if "Mage.Cookies" in b or "/skin/frontend/default/" in b:
            add("Magento", None, "body")

        # WooCommerce
        if "woocommerce" in b.lower():
            add("WooCommerce", None, "body")

        # Google Analytics
        if "google-analytics.com/analytics.js" in b or "gtag(" in b:
            add("Google Analytics", None, "body")

        # Cloudflare (from body)
        if "cf-ray" not in low and ("cdn-cgi/challenge" in b or "__cf_" in b):
            add("Cloudflare", None, "body")

        return techs

    # ── Phase 3: CVE Lookup ───────────────────────────────────────────────────

    def _prioritise(self, techs: list) -> list:
        def rank(t):
            n = t["name"]
            for i, p in enumerate(CVE_PRIORITY):
                if p.lower() in n.lower():
                    return i
            return 999
        return sorted(techs, key=rank)

    def _phase_cve(self, techs: list) -> dict:
        try:
            import nvdlib
        except ImportError:
            self.log("  nvdlib not installed — skipping CVE lookup (run install.sh)")
            return {}

        results = {}
        for tech in techs:
            name    = tech["name"]
            version = tech.get("version")
            query   = f"{name} {version}" if version else name

            self.log(f"  → NVD query: {query}")
            try:
                kwargs = {"keywordSearch": query, "limit": 6, "delay": NVD_DELAY}
                if NVD_API_KEY:
                    kwargs["key"] = NVD_API_KEY
                cve_list = nvdlib.searchCVE(**kwargs)

                cves = []
                for r in cve_list:
                    score, severity = self._extract_score(r)
                    desc = self._extract_desc(r)
                    pub  = str(getattr(r, "published", ""))[:10]
                    cves.append({
                        "id":          r.id,
                        "score":       score,
                        "severity":    severity,
                        "description": desc,
                        "url":         f"https://nvd.nist.gov/vuln/detail/{r.id}",
                        "published":   pub,
                    })

                if cves:
                    results[name] = cves
                    max_s = max((c["score"] or 0) for c in cves)
                    self.log(f"    Found {len(cves)} CVEs  (max CVSS: {max_s})")
                else:
                    self.log(f"    No CVEs found")

            except Exception as e:
                self.log(f"    FAILED: {e}")

        return results

    def _extract_score(self, r) -> tuple:
        """Return (score_float, severity_str) from nvdlib CVE object."""
        try:
            if hasattr(r, "score") and r.score:
                s = r.score
                if isinstance(s, (list, tuple)) and len(s) >= 3:
                    return float(s[1]), str(s[2])
        except Exception:
            pass
        for attr in ("v31score", "v30score", "v2score"):
            sev_attr = attr.replace("score", "severity")
            if hasattr(r, attr) and getattr(r, attr):
                return float(getattr(r, attr)), str(getattr(r, sev_attr, ""))
        return None, None

    def _extract_desc(self, r) -> str:
        try:
            for d in r.descriptions:
                if d.lang == "en":
                    return d.value[:500]
        except Exception:
            pass
        return ""

    # ── Phase 4: CMS Probes ───────────────────────────────────────────────────

    def _phase_cms(self, techs: list) -> list:
        names_lower = [t["name"].lower() for t in techs]
        findings    = []

        if any("wordpress" in n for n in names_lower):
            self.log("  WordPress detected — probing WordPress endpoints...")
            findings += self._probe_wordpress()

        if any("drupal" in n for n in names_lower):
            self.log("  Drupal detected — probing Drupal endpoints...")
            findings += self._probe_drupal()

        if any("joomla" in n for n in names_lower):
            self.log("  Joomla detected — probing Joomla endpoints...")
            findings += self._probe_joomla()

        if not findings:
            self.log("  No known CMS detected (or no findings)")

        return findings

    def _get(self, path: str):
        """GET base_url + path, return (status, body, headers). None on error."""
        try:
            r = requests.get(
                self.base_url + path,
                timeout=8,
                allow_redirects=False,
                verify=False,
                headers={"User-Agent": BROWSER_UA},
            )
            return r.status_code, r.text[:3000], dict(r.headers)
        except Exception:
            return None, "", {}

    def _probe_wordpress(self) -> list:
        findings = []
        probes = [
            ("/wp-json/wp/v2/users",  "User enumeration via WP REST API",   "HIGH"),
            ("/xmlrpc.php",           "XML-RPC endpoint active",             "MEDIUM"),
            ("/wp-login.php",         "WordPress login page exposed",        "INFO"),
            ("/wp-content/plugins/",  "Plugin directory (may list plugins)", "LOW"),
            ("/wp-content/uploads/",  "Uploads directory accessible",        "LOW"),
        ]
        for path, desc, sev in probes:
            status, body, _ = self._get(path)
            if status == 200:
                detail = ""
                if path == "/wp-json/wp/v2/users":
                    try:
                        users = json.loads(body)
                        if isinstance(users, list) and users:
                            names = [u.get("slug") or u.get("name", "?") for u in users[:5]]
                            detail = f"Exposed usernames: {', '.join(names)}"
                            sev    = "HIGH"
                    except Exception:
                        detail = "Endpoint returned JSON (possible user data)"
                elif path == "/xmlrpc.php" and "XML-RPC" in body:
                    detail = "Server confirmed active — valid brute-force vector"
                findings.append({"path": path, "desc": desc, "severity": sev,
                                 "status": status, "detail": detail})
            elif status and status not in (404, 403):
                findings.append({"path": path, "desc": desc, "severity": "INFO",
                                 "status": status, "detail": f"Unexpected response: {status}"})
        return findings

    def _probe_drupal(self) -> list:
        findings = []
        for path, desc, sev in [
            ("/CHANGELOG.txt",  "Drupal version disclosed in CHANGELOG.txt", "HIGH"),
            ("/user/login",     "Drupal login page accessible",              "INFO"),
            ("/admin/",         "Admin panel accessible",                    "INFO"),
        ]:
            status, body, _ = self._get(path)
            if status == 200:
                detail = ""
                if path == "/CHANGELOG.txt":
                    m = re.search(r"Drupal [\d.]+", body)
                    if m:
                        detail = f"Version found: {m.group()}"
                findings.append({"path": path, "desc": desc, "severity": sev,
                                 "status": status, "detail": detail})
        return findings

    def _probe_joomla(self) -> list:
        findings = []
        for path, desc, sev in [
            ("/administrator/",  "Joomla admin panel exposed",          "INFO"),
            ("/README.txt",      "Version disclosure via README.txt",   "MEDIUM"),
            ("/configuration.php-dist", "Config template exposed",      "LOW"),
        ]:
            status, body, _ = self._get(path)
            if status == 200:
                findings.append({"path": path, "desc": desc, "severity": sev,
                                 "status": status, "detail": ""})
        return findings

    # ── Phase 5: Security Headers ─────────────────────────────────────────────

    def _phase_security_headers(self, headers: dict) -> dict:
        low    = {k.lower(): v for k, v in headers.items()}
        checks = []
        for header, name, risk, desc in SECURITY_HEADER_CHECKS:
            present = header.lower() in low
            checks.append({
                "header":  header,
                "name":    name,
                "present": present,
                "risk":    risk,
                "desc":    desc,
                "value":   low.get(header.lower(), ""),
            })

        revealing = []
        for h in REVEALING_HEADERS:
            val = low.get(h.lower(), "")
            if val:
                revealing.append({"header": h, "value": val})

        return {"checks": checks, "revealing": revealing}

    # ── Helpers ───────────────────────────────────────────────────────────────

    @staticmethod
    def _normalize(url: str) -> str:
        url = url.strip()
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        return url

    @staticmethod
    def _base(url: str) -> str:
        p = urlparse(url)
        return f"{p.scheme}://{p.netloc}"
